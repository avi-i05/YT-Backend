import asyncHandler from '../utils/asyncHandler.js';
import jwt from 'jsonwebtoken';
import ApiError  from '../utils/apiErrors.js';
import { User } from '../models/user.model.js';


export const verifyJWT = asyncHandler(async (req, res, next) => {
    try {
        const token = req.cookies?.accessToken || req.header("Authorization")?.replace("Bearer ","");

        // console.log("token: ", token)
        // console.log("secret: ", process.env.ACCESS_TOKEN_SECRET)
        if(!token){
            throw new ApiError(401, "Unauthorized request in accessing token");
        }

        const decodedToken = jwt.verify(token, process.env.ACCESS_TOKEN_SECRET);
 

        if(!decodedToken){
            throw new ApiError(401, "Unauthorized request in decoding token");
        }
    
        const user = await User.findById(decodedToken?._id).select("-password -refreshToken");
    
        if(!user){
            // user not found
            throw new ApiError(404, "User not found");
        }

        req.user = user;
        next();
    } catch (error) {
        throw new ApiError(401, error?.message || "Invalid Access Token");
    }

} )