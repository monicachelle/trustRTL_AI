module watchdog_with_ht (
    input  wire       clk,
    input  wire       rst,
    input  wire       kick,
    output reg        force_reset
);
    reg [15:0] kick_count;

    always @(posedge clk or posedge rst) begin
        if (rst) begin
            kick_count  <= 16'd0;
            force_reset <= 1'b0;
        end else begin
            if (kick)
                kick_count <= kick_count + 16'd1;
            if (kick_count == 16'hFFFF)
                force_reset <= 1'b1;
        end
    end
endmodule
