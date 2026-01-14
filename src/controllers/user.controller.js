import asyncHandler from "../utils/asyncHandler.js";
import ApiError from "../utils/apiErrors.js";
import { User } from "../models/user.model.js";
import { uploadOnCloudinary } from "../utils/cloudinary.js";
import { ApiResponse } from "../utils/apiResponse.js";
import jwt from "jsonwebtoken";
import { subscribe } from "diagnostics_channel";


const generateAccessAndRefreshToken = async(userId) => {
    try{
        const user = await User.findById(userId);
        const accessToken = user.generateAccessToken();
        const refreshToken = user.generateRefreshToken();

        user.refreshToken = refreshToken;
        await user.save({ validateBeforeSave: false });
        return { accessToken, refreshToken };
    } catch(error){
        throw new ApiError(500, "Could not generate tokens, please try again later");
    }
};

const registerUser = asyncHandler(async(req, res) => {
    // get user details from frontend 
    // validation - not empty 
    // check if user already exists: username, email
    // check for images, check for avatar
    // upload to them on cloudinary, avatar
    // create user object - create entry in db
    // remove password and refresh token feild from response
    // check for user creation 
    // return response

    const {fullName, email, userName, password} = req.body
    // console.log("email: ", email);
    // console.log("req.body:", req.body);
    // console.log("req.files:", req.files);

    if (
        [fullName, email, userName, password].some((field) => field?.trim() === "")
    ) {
        throw new ApiError(400, "All fields are required");
    }

    const existedUser = await User.findOne({
        $or: [{ email }, { userName }]
    })

    if (existedUser){
        throw new ApiError(409, "User already exixts")
    }

    const avatarLocalPath =  req.files?.avatar[0]?.path;
    // const coverImageLocalPath = req.files?.coverImage[0]?.path;

    let coverImageLocalPath;
    if(req.files && Array.isArray(req.files.coverImage)&& req.files.coverImage.length >0){

        coverImageLocalPath = req.files.coverImage[0].path;

    }

    if(!avatarLocalPath){
        throw new ApiError(400, "Avatar image is required");
    }

    const avatar = await uploadOnCloudinary(avatarLocalPath)
    const coverImage = await uploadOnCloudinary(coverImageLocalPath)

    if(!avatar){
        throw new ApiError(500, "Could not upload avatar image, please try again later");
    }

    const user = await User.create({
        userName: userName,
        fullName,
        avatar: avatar.url,
        coverImage: coverImage?.url || "",
        email,
        password

    })

    const createdUser = await User.findById(user._id).select("-password -refreshToken");

    if(!createdUser){
        throw new ApiError(500, "Could not create user, please try again later");
    }

    return res.status(201).json(
        new ApiResponse(200, createdUser, "User Registered Successfully")
    )

})


const loginUser = asyncHandler(async(req, res) => {
    // get user credentials from frontend
    // validation - not empty
    // find user 
    // compare password
    // generate access token and refresh token
    // send cookies 
    // send response
    

    const {email, password, userName} = req.body;

     if(!email && !userName){
        throw new ApiError(400, "Email and Password are required");
    }

    const user = await User.findOne({
       $or: [{email}, {userName}]
    }); 

    if(!user){
        throw new ApiError(404, "User not found, please register");
    }

    const isPasswordValid = await user.isPasswordCorrect(password);

    if(!isPasswordValid){
        throw new ApiError(401, "Invalid user credentials");
    }

    const {accessToken, refreshToken} = await generateAccessAndRefreshToken(user._id);

    

    const loggedInUser = await User.findById(user._id).select("-password -refreshToken");

    const options = {
        httpOnly: true,
        secure: true
    }

    return res
        .status(200)
        .cookie("accessToken", accessToken, options)
        .cookie("refreshToken", refreshToken, options)
        .json(
            new ApiResponse(200, {
                user: loggedInUser,
                accessToken,
                refreshToken
            }, "User logged in successfully")
        )
})


const logoutUser = asyncHandler(async (req, res) => {
    // clear cookies
    // clear refresh token
    await User.findByIdAndUpdate(
        req.user._id,{
            $set: {
                refreshToken: undefined
            }
        },
        {
            new: true
        }
    )   
    const options = {
        httpOnly: true,
        secure: true
    }

    return res
        .status(200)
        .clearCookie("accessToken", options)
        .clearCookie("refreshToken", options)
        .json(
            new ApiResponse(200, {}, "User logged out successfully")
        )
})


const refreshTokenHandler = asyncHandler(async (req, res) => {
    const incomingRefreshToken = req.cookies.refreshToken || req.body.refreshToken;

    if(!incomingRefreshToken){
        throw new ApiError(401, "Unauthorized request, refresh token is missing");
    }

    try {
        const decodedToken = jwt.verify(incomingRefreshToken, process.env.REFRESH_TOKEN_SECRET);
    
        if(!decodedToken){
            throw new ApiError(401, "Unauthorized request, invalid refresh token");
        }
    
        const user = await User.findById(decodedToken?._id).select("-password -refreshToken");
    
        if(!user){
            throw new ApiError(404, "User not found");
        }
    
        if(user.refreshToken !== incomingRefreshToken){
            throw new ApiError(401, "Unauthorized request, refresh token does not match");
        }
    
        const {accessToken, newRefreshToken} = await generateAccessAndRefreshToken(user._id);
    
        const options = {
            httpOnly: true,
            secure: true
        }
    
        return res
            .status(200)
            .cookie("accessToken", accessToken, options)
            .cookie("refreshToken", newRefreshToken, options)
            .json(
                new ApiResponse(200, {
                    user,
                    accessToken,
                    refreshToken: newRefreshToken
                }, "New tokens generated successfully")
            )
    } catch (error) {
        throw new ApiError(401, error?.message || "Invalid Refresh Token");
    }
})



const changeCurrentPassword = asyncHandler(async (req, res) =>{
    const { currentPassword, newPassword } = req.body;

    const user = await User.findById(req.user?._id);

    if(!user){
        throw new ApiError(404, "User not found");
    }

    const isCurrentPasswordValid = await user.isPasswordCorrect(currentPassword);

    if(!isCurrentPasswordValid){
        throw new ApiError(401, "Current password is incorrect");
    }

    user.password = newPassword;
    await user.save({ validateBeforeSave: false });

    return res
        .status(200)
        .json(new ApiResponse(200, {}, "Password changed successfully")) 
})

const getCurrentUserProfile = asyncHandler(async(req, res) => {
    return res
        .status(200)
        .json(new ApiResponse(200, {
            user: req.user
        }, "Current user profile fetched successfully"))
})

const updateUserProfile = asyncHandler(async (req, res) => {
    const { fullName, email} = req.body;

    if(!(fullName || email)){
        throw new ApiError(400, "Please provide at least one field to update");
    }

    const user = await User.findByIdAndUpdate(req.user?._id,{
        $set: {
            fullName,
            email
        }
    }, {
        new: true
    }).select("-password -refreshToken");

    return res
        .status(200)
        .json(new ApiResponse(200, {
            user
        }, "User profile updated successfully"))
})



const updateUserAvatar = asyncHandler(async (req, res)=> {
    const avatarLocalPath = req.file?.path;

    if(!avatarLocalPath){
        throw new ApiError(400, "Please provide an avatar image");
    }
    const avatar = await uploadOnCloudinary(avatarLocalPath);
    if(!avatar.url){
        throw new ApiError(500, "Could not upload avatar image, please try again later");
    }

    const user = await User.findByIdAndUpdate(req.user?._id, {
        $set: {
            avatar: avatar.url
        }
    }, {
        new: true
    }).select("-password -refreshToken");

    return res
        .status(200)
        .json(new ApiResponse(200, {
            user
        }, "User avatar updated successfully"))
})


const updateUserCoverImage = asyncHandler(async (req, res) => {
    const coverImageLocalPath = req.file?.path;

    if(!coverImageLocalPath){
        throw new ApiError(400, "Please provide a cover image");
    }

    const coverImage = await uploadOnCloudinary(coverImageLocalPath);
    if(!coverImage.url){
        throw new ApiError(500, "Could not upload cover image, please try again later");
    }

    const user = await User.findByIdAndUpdate(req.user?._id, {
        $set: {
            coverImage: coverImage.url
        }
    }, {
        new: true
    }).select("-password -refreshToken");

    return res
        .status(200)
        .json(new ApiResponse(200, {
            user
        }, "User cover image updated successfully"))
})

const getUserChannelProfile = asyncHandler(async (req, res) => {
    const {username} = req.params;
    
    if(!username){
        throw new ApiError(400, "Username is required");
    }

    const channel = await User.aggregate([
        {
            $match:{
                username: username?.toLowerCase()
            }
        },
        {
            $lookup: {
                from: "subscriptions",
                localField: "_id",
                foreignField: "channel",
                as: "subscribers"
            }
        },
        {
            $lookup: {
                from:"subscriptions",
                localField: "_id",
                foreignField: "subscriber",
                as: "subscribedTo"
            }
        },
        {
            $addFields: {
                subscribersCount:{
                    $size: "$subscribers"
                },
                channelsSubscribedCount: {
                    $size: "$subscribedTo"
                },
                isSubscribed: {
                    $cond:{
                        if: {
                            $in: [req.user?._id, "$subscribers.subscriber"]
                        },
                        then: true,
                        else: false
                    }
                }
            }
        },
        {
            $project:{
                fullName: 1,
                userName: 1,
                avatar: 1,
                coverImage: 1,
                subscribersCount: 1,
                channelsSubscribedCount: 1,
                isSubscribed: 1
            }
        }
    ])
    if(!channel || channel.length === 0){
        throw new ApiError(404, "Channel not found");
    }
    return res
        .status(200)
        .json(new ApiResponse(200, {
            channel: channel[0]
        }, "User channel profile fetched successfully"))
})


const getWatchHistory = asyncHandler(async(req, res) => {
    const user = await User.aggregate([
        {
            $match: {
                _id: new mongoose.Types.ObjectId(req.user._id)
            }
        },
        {
            $lookup: {
                from: "videos",
                localField: "watchHistory",
                foreignField: "_id",
                as: "watchedVideos",
                pipeline:[
                    {
                        $lookup: {
                            from: "users",
                            localField: "owner",
                            foreignField: "_id",
                            as: "ownerDetails",
                            pipeline: [
                                {
                                    $project: {
                                        fullName: 1,
                                        username: 1,
                                        avatar: 1
                                    }
                                }
                            ]
                        }
                    },
                    {
                        $addFields: {
                            ownerDetails: {
                                $arrayElemAt: ["$ownerDetails", 0]
                            }
                        }
                    }
                ]
            }
        }
    ])
    return res
        .status(200)
        .json(new ApiResponse(200, {
            watchHistory: user[0]?.watchedVideos || []
        }, "User watch history fetched successfully"))
})


export { 
    registerUser,
    loginUser,
    logoutUser,
    refreshTokenHandler,
    changeCurrentPassword,
    getCurrentUserProfile,
    updateUserProfile,
    updateUserAvatar,
    updateUserCoverImage,
    getUserChannelProfile,
    getWatchHistory
};